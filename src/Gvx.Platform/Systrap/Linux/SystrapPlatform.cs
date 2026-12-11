// Port of pkg/sentry/platform/systrap: systrap.go (the platform, its
// context, New, and the registration), systrap_amd64.go, filters.go,
// filters_amd64.go, filters_arm64.go, and initSeccompNotify and initSysmsgThreadPriority of
// subprocess.go. The engine runs on linux/amd64 and linux/arm64 hosts.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Hostmm;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using Gvx.Timing;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using LinuxAbi = Gvx.Abi.Linux;
using MemutilPkg = Gvx.Memutil.Memutil;
using TaskContext = Gvx.IContext;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>An execution context of the systrap platform (Go: platformContext).</summary>
internal sealed class SystrapContext : IContext, Interrupt.IReceiver
{
    /// <summary>The signal information, if and when a signal arrives.</summary>
    internal SignalInfo SignalInfo;

    /// <summary>The interrupt forwarder.</summary>
    internal readonly Interrupt.Forwarder InterruptForwarder = new();

    /// <summary>The shared slot; written on the task thread, read by NotifyInterrupt.</summary>
    internal SharedContext? SharedContextField;

    /// <summary>The Sentry changed the FP state; the stub must load it.</summary>
    internal bool NeedRestoreFPState = true;

    /// <summary>The Sentry does not hold the full state of the thread.</summary>
    internal bool NeedToPullFullState;

    /// <summary>Infers the access of faults the host reports without one.</summary>
    internal FaultAccessInferrer FaultAccess;

    // Go: subBlockContext.
    internal ulong SubBlockSeq;
    internal ulong SubBlockChanges;
    internal int SubBlockRetries;

    internal SystrapContext() => InterruptForwarder.Dst = this;

    /// <summary>The shared slot of the context (Go: sharedContext).</summary>
    internal SharedContext? SharedContext
    {
        get => Volatile.Read(ref SharedContextField);
        set => Volatile.Write(ref SharedContextField, value);
    }

    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac)
    {
        if (!NeedToPullFullState)
        {
            return null;
        }
        ((Subprocess)addressSpace).PullFullState(this, ac);
        NeedToPullFullState = false;
        return null;
    }

    public void FullStateChanged()
    {
        NeedRestoreFPState = true;
        NeedToPullFullState = false;
    }

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = AccessType.NoAccess;
        var s = (Subprocess)mm.AddressSpace()!;
        if (s.Dead)
        {
            return SystrapPlatform.ErrDeadSubprocessContext;
        }
        Errno e = s.ActivateContext(this);
        if (e != Errno.NOERRNO)
        {
            return SystrapPlatform.ErrorOf(e);
        }
        while (true)
        {
            s.BeforeSubBlockSwitch(ctx, this, mm);
            bool isSyscall = s.SwitchToApp(this, ac, out bool needPatch, out AccessType swAt, out ContextError? err);
            if (err is not null)
            {
                return err;
            }
            // Expose the application PC before the Sentry can report a ptrace stop.
            Addr ip = s.Usertrap!.RewindPC(ctx, new Addr(ac.IP()), mm, out Exception? rewindErr);
            if (rewindErr is not null)
            {
                return RewindFailed(s, rewindErr);
            }
            ac.SetIP(ip.Value);
            if (needPatch)
            {
                s.Usertrap.PatchSyscall(ctx, ac, mm);
            }
            if (!isSyscall && SignalInfo.Signo == LinuxAbi.SIGILL)
            {
                Exception? fe = s.Usertrap.HandleFault(ctx, ac, mm);
                if (ReferenceEquals(fe, UsertrapErrors.ErrFaultSyscall))
                {
                    isSyscall = true;
                }
                else if (ReferenceEquals(fe, UsertrapErrors.ErrFaultRestart))
                {
                    continue;
                }
                else if (fe is not null)
                {
                    HandleFaultFailed(fe);
                }
            }
            if (isSyscall)
            {
                return null;
            }

            SignalInfo si = SignalInfo;
            if (s.ResolveSubBlockFault(this, ac, ref si, ref swAt))
            {
                continue;
            }
            // A CPUID instruction?
            if (si.Signo == LinuxAbi.SIGSEGV && Platform.TryCPUIDEmulate(ctx, mm, ac))
            {
                continue;
            }
            info = si;
            at = swAt;
            return Platform.ErrContextSignal;
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static Exception RewindFailed(Subprocess s, Exception err)
    {
        Log.Warningf($"Killing subprocess after failing to rewind a syscall trampoline PC: {err.Message}");
        s.Kill();
        return err;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void HandleFaultFailed(Exception err) => Log.Warningf($"usertrap.HandleFault failed: {err.Message}");

    public void Interrupt() => InterruptForwarder.NotifyInterrupt();

    public void Preempt()
    {
    }

    public void NotifyInterrupt() => SharedContext?.NotifyInterrupt();

    public void Release() => Interlocked.Exchange(ref SharedContextField, null)?.Release();

    public void PrepareSleep()
    {
        SharedContext? ctx = SharedContext;
        if (ctx is null)
        {
            return;
        }
        if (!ctx.Sleeping)
        {
            ctx.Sleeping = true;
            ctx.Subprocess.DecAwakeContexts();
        }
    }

    public void PrepareUninterruptibleSleep()
    {
    }

    public void PrepareStop() => PrepareSleep();

    public void PrepareExecve()
    {
    }

    public void PrepareExit()
    {
    }

    public int LastCPUNumber() => NoCPUNumbers.LastCPUNumber();
}

/// <summary>The seccomp-based platform (Go: Systrap).</summary>
public sealed class SystrapPlatform : IPlatform, IHostBlockPlatform
{
    /// <summary>The registered name.</summary>
    public const string Name = "systrap";

    private static readonly Lock s_initMu = new();
    private static bool s_initialized;
    private static bool s_monitorStarted;

    /// <summary>The largest number of sysmsg threads of a subprocess (Go: maxSysmsgThreads).</summary>
    internal static long MaxSysmsgThreads;

    /// <summary>The largest number of child threads of a subprocess (Go: maxChildThreads).</summary>
    internal static long MaxChildThreads;

    /// <summary>Whether syscall patching is off; once set it stays set (Go: disableSyscallPatching).</summary>
    internal static bool DisableSyscallPatching;

    /// <summary>The architecture state of an amd64 host (Go: archState).</summary>
    internal static ArchStateAmd64 ArchState;

    /// <summary>The architecture state of an arm64 host (Go: archState).</summary>
    internal static ArchStateArm64 ArchStateA64;

    /// <summary>The FP state length of the host (Go: archState.FpLen).</summary>
    internal static long FpLen => LinuxArch.IsArm64 ? ArchStateA64.FpLen() : ArchState.FpLen();

    /// <summary>Whether the host has seccomp user notifications (Go: seccompNotifyIsSupported).</summary>
    internal static bool SeccompNotifyIsSupported;

    /// <summary>The nice value of sysmsg threads (Go: sysmsgThreadPriority).</summary>
    internal static long SysmsgThreadPriority;

    private static readonly Lazy<long> s_priority = new(() =>
    {
        // The raw syscall returns 20 - nice, as Go's unix.Getpriority does.
        long prio = Posix.RawSyscall6(Nr.Getpriority, LinuxAbi.PRIO_PROCESS, 0, 0, 0, 0, 0);
        if (prio < 0)
        {
            throw new InvalidOperationException("unable to get current scheduling priority");
        }
        // Sysmsg threads run one priority lower than the Sentry.
        return 20 - prio + 1;
    });

    /// <summary>
    /// Creates the trap table state of an address space (Go: usertrap.New).
    /// Tests can replace it.
    /// </summary>
    public static Func<bool, IUsertrapState> UsertrapFactory { get; set; } =
        disabled => LinuxArch.IsArm64 ? new UsertrapStateArm64() : new UsertrapState(disabled);

    /// <summary>A switch on a dead subprocess (Go: errDeadSubprocessContext).</summary>
    internal static readonly ContextError ErrDeadSubprocessContext = new(new InvalidOperationException("subprocess died"), Errno.ECHILD);

    private readonly UseHostGlobalMemoryBarrier _memBarrier;
    private readonly MemoryFile _memoryFile;

    private SystrapPlatform(UseHostGlobalMemoryBarrier memBarrier, MemoryFile memoryFile)
    {
        _memBarrier = memBarrier;
        _memoryFile = memoryFile;
    }

    /// <summary>A corrupted shared memory error (Go: corruptedSharedMemoryErr).</summary>
    internal static ContextError CorruptedSharedMemoryErr(string additional) =>
        new(new InvalidOperationException($"systrap corrupted memory: {additional}"), Errno.EPERM);

    /// <summary>An exception for an engine error.</summary>
    internal static Exception ErrorOf(Errno e) => (uint)e < (uint)GoErr.Base ? new LinuxErrorException(e) : new InvalidOperationException(SystrapErr.Text(e));

    /// <summary>Registers the platform type, as Go's package init does. Idempotent.</summary>
    public static void Register() => Platform.Register(Name, new Constructor());

    /// <summary>
    /// Returns a new platform (Go: New). The first call maps the stub and
    /// creates the source process of the pool. Only linux/amd64 and linux/arm64
    /// hosts are supported.
    /// </summary>
    public static Exception? New(Options opts, out SystrapPlatform? platform)
    {
        platform = null;
        if (!OperatingSystem.IsLinux() ||
            (RuntimeInformation.ProcessArchitecture != Architecture.X64 && RuntimeInformation.ProcessArchitecture != Architecture.Arm64))
        {
            throw new PlatformNotSupportedException("the systrap Linux engine runs on linux/amd64 and linux/arm64 hosts only");
        }
        Exception? err = SubBlockLayer.CheckHost();
        if (err is not null)
        {
            return err;
        }
        Task<HostMemBarrier> mbCh = Hostmm.Hostmm.Probe(false);
        MemoryFile mf;
        lock (s_initMu)
        {
            if (!DisableSyscallPatching)
            {
                DisableSyscallPatching = opts.DisableSyscallPatching;
            }
            if (MaxSysmsgThreads == 0)
            {
                if (LinuxArch.IsArm64)
                {
                    ArchStateA64.Init(Gvx.Cpuid.Arm64.Cpuid.HostFeatureSet());
                }
                else
                {
                    ArchState.Init(X86.HostFeatureSet());
                }
                MaxSysmsgThreads = Gvx.Gomaxprocs.Gomaxprocs.Base();
                // The syscall thread is one more child.
                MaxChildThreads = SysmsgBudget.SysmsgThreadLimitLinux(MaxSysmsgThreads) + 1;
            }

            err = CreateMemoryFile(out mf);
            if (err is not null)
            {
                return err;
            }
            opts.StartupTimer.Reached("systrap memory file created");

            if (!s_initialized)
            {
                s_initialized = true;
                if (LinuxArch.IsArm64)
                {
                    // Go: configureSystrapAddressSpace, before any Context64 exists.
                    Gvx.Sentry.Arch.Arm64.Context64.ConfigureAddressSpace(Ptrace.TaskSize.Value);
                }
                FastPath.NeverEnable = opts.DisableFastPath || Math.Min(Environment.ProcessorCount, MaxSysmsgThreads) == 1;
                Dispatcher.InitSleepTimeouts();
                LinuxStub.Init(MaxChildThreads, DisableSyscallPatching, Dispatcher.DeepSleepTimeout);
                opts.StartupTimer.Reached("systrap stub initialized");

                // The source of the pool comes before any other process.
                Errno e = Subprocess.New(createSource: true, mf, seccompNotify: false, DisableSyscallPatching, out Subprocess? source);
                if (e != Errno.NOERRNO)
                {
                    mf.Destroy();
                    s_initialized = false;
                    return new InvalidOperationException($"initialize systrap: {SystrapErr.Text(e)}");
                }
                opts.StartupTimer.Reached("systrap source process created");
                // The source is never released by a memory manager.
                source!.DecRef(null);
                SubprocessPool.Source = source;
                SysmsgThreadPriority = s_priority.Value;
                InitSeccompNotify();
            }
            if (!FastPath.NeverEnable && !s_monitorStarted)
            {
                s_monitorStarted = true;
                long n = MaxSysmsgThreads;
                new Thread(() => FastPath.Control(n)) { IsBackground = true, Name = "systrap-fastpath" }.Start();
            }
        }
        opts.StartupTimer.Reached("waiting for membarrier");
        HostMemBarrier memBarrier = mbCh.GetAwaiter().GetResult();
        opts.StartupTimer.Reached("host membarrier probed");
        platform = new SystrapPlatform(new UseHostGlobalMemoryBarrier(memBarrier), mf);
        return null;
    }

    /// <summary>
    /// Starts a ptrace worker that runs initWorker first, such as a Landlock
    /// setup, and forks a new source stub on it before seccomp blocks clone
    /// (Go: RefreshSourceForLockdown). Idle stubs of the old source are destroyed.
    /// </summary>
    public Exception? RefreshSourceForLockdown(Func<Exception?>? initWorker = null)
    {
        for (Subprocess? sp = SubprocessPool.FetchAvailable(); sp is not null; sp = SubprocessPool.FetchAvailable())
        {
            sp.DestroyIdle();
        }
        if (SubprocessPool.Source is null)
        {
            return null;
        }
        PtraceWorker newWorker;
        try
        {
            newWorker = PtraceWorker.Start(initWorker);
        }
        catch (InvalidOperationException e)
        {
            return new InvalidOperationException($"systrap: refresh source stub for lockdown: {e.Message}", e);
        }
        PtraceWorker? oldWorker = PtraceWorker.Swap(newWorker);
        Errno err = Subprocess.New(createSource: true, SubprocessPool.Source.MemoryFile, seccompNotify: false, DisableSyscallPatching, out Subprocess? newSource);
        if (err != Errno.NOERRNO)
        {
            PtraceWorker.Swap(oldWorker);
            newWorker.Close();
            return new InvalidOperationException($"systrap: refresh source stub for lockdown: {SystrapErr.Text(err)}");
        }
        newSource!.DecRef(null);
        Subprocess oldSource = SubprocessPool.Source;
        SubprocessPool.Source = newSource;
        oldSource.DestroyIdle();
        oldWorker?.Close();
        return null;
    }

    /// <summary>Whether the host supports seccomp listeners (Go: initSeccompNotify).</summary>
    private static void InitSeccompNotify()
    {
        long r = Posix.RawSyscall6(Nr.Seccomp, LinuxAbi.SECCOMP_SET_MODE_FILTER, LinuxAbi.SECCOMP_FILTER_FLAG_NEW_LISTENER, 0, 0, 0, 0);
        Errno e = Gvx.Host.HostErrno.FromResult(r);
        switch (e)
        {
            case Errno.EFAULT:
                SeccompNotifyIsSupported = true;
                break;
            case Errno.EINVAL:
            case Errno.ENOSYS:
            case Errno.EPERM:
            case Errno.EACCES:
                Log.Warningf($"PERF: Seccomp user-space notification mechanism isn't supported or permitted by the host ({e.Message()}).");
                break;
            default:
                throw new InvalidOperationException($"seccomp returns unexpected code: {(int)e}");
        }
    }

    private static Exception? CreateMemoryFile(out MemoryFile mf)
    {
        mf = null!;
        Errno e = MemutilPkg.CreateMemFD("systrap-memory", 0, out long fd);
        if (e != Errno.NOERRNO)
        {
            return new InvalidOperationException($"error creating memfd: {e.Message()}");
        }
        e = MemoryFile.NewMemoryFile(fd, new MemoryFileOpts(), out MemoryFile? m);
        if (e != Errno.NOERRNO)
        {
            Posix.Close((int)fd);
            return new InvalidOperationException($"error creating pgalloc.MemoryFile: {e.Message()}");
        }
        mf = m!;
        return null;
    }

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => _memBarrier.HaveGlobalMemoryBarrier();

    /// <summary>Zero: the host manages page tables, so mapping cost does not depend on size.</summary>
    public ulong MapUnit() => 0;

    public Addr MinUserAddress() => Platform.SystemMMapMinAddr();

    /// <summary>The first address that applications may not use (Go: maxStubUserAddress).</summary>
    public Addr MaxUserAddress() => new(LinuxStub.MaxStubUserAddress);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        Errno e = Subprocess.New(createSource: false, _memoryFile, seccompNotify: true, opts.DisableSyscallPatching, out Subprocess? sp);
        addressSpace = sp;
        return e == Errno.NOERRNO ? null : ErrorOf(e);
    }

    public IContext NewContext(TaskContext ctx) => new SystrapContext();

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public Exception? GlobalMemoryBarrier() => _memBarrier.GlobalMemoryBarrier();

    public ISeccompInfo SeccompInfo() => new SystrapSeccomp();

    /// <summary>The number of sysmsg threads of a subprocess (Go: maxSysmsgThreads).</summary>
    public long ConcurrencyCount() => MaxSysmsgThreads;

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();

    /// <summary>The host block size, or zero when guest pages map directly (Go: HostBlockSize).</summary>
    public ulong HostBlockSize() => SubBlockLayer.Enabled() ? SubBlockLayer.BlockSize : 0;

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = SystrapPlatform.New(opts, out SystrapPlatform? p);
            platform = p;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => [new SystrapSeccomp()];
    }
}

/// <summary>The seccomp information of the systrap platform (Go: systrapSeccomp).</summary>
public sealed class SystrapSeccomp : ISeccompInfo
{
    /// <summary>The variable of the sysmsg thread priority.</summary>
    public const string SysmsgThreadPriorityVarName = "systrap_sysmsg_thread_priority";

    /// <summary>The variable of the process id, known only at run time.</summary>
    public const string SelfPIDVarName = "systrap_self_pid";

    private static readonly Lazy<long> s_priority = new(() =>
    {
        long prio = Posix.RawSyscall6(Nr.Getpriority, LinuxAbi.PRIO_PROCESS, 0, 0, 0, 0, 0);
        if (prio < 0)
        {
            throw new InvalidOperationException("unable to get current scheduling priority");
        }
        return 20 - prio + 1;
    });

    public Values? Variables()
    {
        var vars = new Values();
        vars.SetUint64(SysmsgThreadPriorityVarName, (ulong)s_priority.Value);
        vars.SetUint64(SelfPIDVarName, (ulong)Environment.ProcessId);
        return vars;
    }

    public string ConfigKey() => "systrap";

    public SyscallRules SyscallFilters(Values? vars) => SyscallFiltersFor(LinuxArch.IsArm64, vars);

    /// <summary>The platform filters of an architecture (Go: SyscallFilters with archSyscallFilters).</summary>
    internal static SyscallRules SyscallFiltersFor(bool arm64, Values? vars) => new SyscallRules(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)(arm64 ? NrArm64.Ptrace : NrAmd64.Ptrace)] = new Or(
            new PerArg(new EqualTo(LinuxAbi.PTRACE_ATTACH)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_CONT), new AnyValue(), new EqualTo(0), new EqualTo(0)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_GETEVENTMSG)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_GETREGSET), new AnyValue(), new EqualTo(LinuxAbi.NT_PRSTATUS)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_GETSIGINFO)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_SETOPTIONS), new AnyValue(), new EqualTo(0),
                new EqualTo(LinuxAbi.PTRACE_O_TRACESYSGOOD | LinuxAbi.PTRACE_O_TRACEEXIT | LinuxAbi.PTRACE_O_EXITKILL | LinuxAbi.PTRACE_O_TRACEFORK)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_SETREGSET), new AnyValue(), new EqualTo(LinuxAbi.NT_PRSTATUS)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_SETSIGMASK), new AnyValue(), new EqualTo(8)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_SYSEMU), new AnyValue(), new EqualTo(0), new EqualTo(0)),
            new PerArg(new EqualTo(LinuxAbi.PTRACE_DETACH))),
        [(ulong)(arm64 ? NrArm64.Tgkill : NrAmd64.Tgkill)] = new MatchAll(),
        [(ulong)(arm64 ? NrArm64.RtTgsigqueueinfo : NrAmd64.RtTgsigqueueinfo)] = new PerArg(
            new EqualTo(vars?.GetUint64(SelfPIDVarName) ?? 0),
            new AnyValue(), // tid
            new EqualTo((ulong)LinuxAbi.SIGKILL)),
        [(ulong)(arm64 ? NrArm64.Wait4 : NrAmd64.Wait4)] = new MatchAll(),
        [(ulong)(arm64 ? NrArm64.Ioctl : NrAmd64.Ioctl)] = new Or(
            new PerArg(new NonNegativeFD(), new EqualTo(LinuxAbi.SECCOMP_IOCTL_NOTIF_RECV)),
            new PerArg(new NonNegativeFD(), new EqualTo(LinuxAbi.SECCOMP_IOCTL_NOTIF_SEND)),
            new PerArg(new NonNegativeFD(), new EqualTo(LinuxAbi.SECCOMP_IOCTL_NOTIF_SET_FLAGS), new EqualTo(LinuxAbi.SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP))),
        [(ulong)(arm64 ? NrArm64.Waitid : NrAmd64.Waitid)] = new PerArg(
            new EqualTo(LinuxAbi.P_PID),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(LinuxAbi.WEXITED | LinuxAbi.WNOHANG | LinuxAbi.WNOWAIT)),
        [(ulong)(arm64 ? NrArm64.Setpriority : NrAmd64.Setpriority)] = new PerArg(
            new EqualTo(LinuxAbi.PRIO_PROCESS),
            new AnyValue(),
            new EqualTo(vars?.GetUint64(SysmsgThreadPriorityVarName) ?? 0)),
    }).Merge(arm64 ? SystrapArm64.ArchSyscallFilters() : new SyscallRules());

    /// <summary>The hottest syscalls of the platform (Go: hottestSyscalls).</summary>
    public ulong[]? HottestSyscalls() => HottestSyscallsFor(LinuxArch.IsArm64);

    /// <summary>The hottest syscalls of an architecture (Go: hottestSyscalls).</summary>
    internal static ulong[]? HottestSyscallsFor(bool arm64) => arm64 ? SystrapArm64.HottestSyscalls() : [NrAmd64.Futex, NrAmd64.Nanosleep];
}

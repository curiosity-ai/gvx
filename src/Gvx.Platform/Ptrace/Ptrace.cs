// Port of pkg/sentry/platform/ptrace: ptrace.go, ptrace_amd64.go (the
// archContext lives in Subprocess.cs), filters.go, subprocess_amd64.go
// (createStub's seccomp probe), and stubfilter_precompiled.go.
//
// Go builds the precompiled stub programs into the binary; the port
// precompiles them once at first use with the same stubfilter code.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Hostmm;
using Gvx.Timing;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using BpfInstruction = Gvx.Bpf.Instruction;
using LinuxAbi = Gvx.Abi.Linux;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using Registers = Gvx.Abi.Amd64.PtraceRegs;
using StubfilterPkg = Gvx.Sentry.Platform.Ptrace.Stubfilter.Stubfilter;
using Sysno = Gvx.Host.Sysno;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Ptrace;

/// <summary>An execution context of the ptrace platform (Go: context).</summary>
internal sealed class PtraceContext : IContext, Interrupt.IReceiver
{
    /// <summary>The architecture part.</summary>
    internal ArchContext Arch;

    /// <summary>The signal information, if and when a signal arrives.</summary>
    internal SignalInfo SignalInfo;

    /// <summary>The interrupt forwarder.</summary>
    internal readonly Interrupt.Forwarder InterruptForwarder = new();

    private TracedThread? _thread;

    /// <summary>Protects the fault fields.</summary>
    internal readonly Lock Mu = new();

    /// <summary>If not null, the last switch ended in a fault while running this subprocess. Only Switch sets it.</summary>
    internal Subprocess? LastFaultSP;

    /// <summary>The last faulting address; valid while LastFaultSP is set.</summary>
    internal Addr LastFaultAddr;

    /// <summary>The address of the last faulting instruction; valid while LastFaultSP is set.</summary>
    internal Addr LastFaultIP;

    internal PtraceContext() => InterruptForwarder.Dst = this;

    /// <summary>The subprocess thread of the last switch.</summary>
    internal TracedThread? Thread
    {
        get => Volatile.Read(ref _thread);
        set => Volatile.Write(ref _thread, value);
    }

    public void NotifyInterrupt() => Thread?.NotifyInterrupt();

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        var s = (Subprocess)mm.AddressSpace()!;
        var ac64 = (Amd64Context)ac;
        while (true)
        {
            bool isSyscall = s.SwitchToApp(this, ac64, out Exception? err);
            if (err is not null)
            {
                info = null;
                at = AccessType.NoAccess;
                return err;
            }

            Subprocess? faultSP = null;
            Addr faultAddr = default, faultIP = default;
            if (!isSyscall && SignalInfo.Signo == (int)LinuxAbi.SIGSEGV)
            {
                faultSP = s;
                faultAddr = new Addr(SignalInfo.Addr());
                faultIP = new Addr(ac.IP());
            }

            // Record the outcome of this switch.
            Subprocess? lastFaultSP;
            Addr lastFaultAddr, lastFaultIP;
            lock (Mu)
            {
                lastFaultSP = LastFaultSP;
                lastFaultAddr = LastFaultAddr;
                lastFaultIP = LastFaultIP;
                // This context may not be in s.Contexts yet, so a concurrent
                // Unmap misses it. Only later Unmap calls matter.
                LastFaultSP = faultSP;
                LastFaultAddr = faultAddr;
                LastFaultIP = faultIP;
            }

            // Record it in the subprocesses.
            if (lastFaultSP != faultSP)
            {
                if (lastFaultSP is not null)
                {
                    lock (lastFaultSP.Mu)
                    {
                        lastFaultSP.Contexts.Remove(this);
                    }
                }
                if (faultSP is not null)
                {
                    lock (faultSP.Mu)
                    {
                        faultSP.Contexts.Add(this);
                    }
                }
            }

            if (isSyscall)
            {
                info = null;
                at = AccessType.NoAccess;
                return null;
            }

            SignalInfo si = SignalInfo;
            if (faultSP is null)
            {
                // Non-fault signal.
                info = si;
                at = AccessType.NoAccess;
                return Platform.ErrContextSignal;
            }

            // See if this is a CPUID instruction.
            if (si.Signo == (int)LinuxAbi.SIGSEGV && Platform.TryCPUIDEmulate(ctx, mm, ac))
            {
                continue;
            }

            // ptrace does not expose the fault type. It was an instruction
            // fault if the address is the instruction pointer, and a write
            // fault if the fault repeats.
            var acc = AccessType.ReadOnly;
            if (faultAddr == faultIP)
            {
                acc = acc with { Execute = true };
            }
            if (lastFaultSP == faultSP && lastFaultAddr == faultAddr && lastFaultIP == faultIP)
            {
                acc = acc with { Write = true };
            }
            info = si;
            at = acc;
            return Platform.ErrContextSignal;
        }
    }

    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac) => null;

    public void FullStateChanged()
    {
    }

    public void Interrupt() => InterruptForwarder.NotifyInterrupt();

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

/// <summary>The ptrace platform (Go: PTrace).</summary>
public sealed class PTrace : IPlatform
{
    private static readonly Lock s_initMu = new();
    private static bool s_initialized;

    private readonly UseHostGlobalMemoryBarrier _memBarrier;

    private PTrace(UseHostGlobalMemoryBarrier memBarrier) => _memBarrier = memBarrier;

    /// <summary>The registered name.</summary>
    public const string Name = "ptrace";

    /// <summary>Registers the platform type, as Go's package init does. Idempotent.</summary>
    public static void Register() => Platform.Register(Name, new Constructor());

    /// <summary>Returns a new platform with default options.</summary>
    public static Exception? New(out PTrace? platform) => NewWithOptions(new Options(), out platform);

    /// <summary>
    /// Returns a new platform. The first call maps the stub and creates the
    /// master subprocess. Only linux/amd64 hosts are supported.
    /// </summary>
    public static Exception? NewWithOptions(Options opts, out PTrace? platform)
    {
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            throw new PlatformNotSupportedException("the ptrace platform runs on linux/amd64 hosts only");
        }
        Task<HostMemBarrier> mbCh = Hostmm.Hostmm.Probe(false);
        lock (s_initMu)
        {
            if (!s_initialized)
            {
                // Go panics here and the process dies. A throw would otherwise
                // leave a half-initialized platform with no master, so the flag
                // is set only once the master exists.
                Stub.Init();
                opts.StartupTimer.Reached("ptrace stub initialized");

                // The master process of the global pool comes before any other.
                Exception? err = Subprocess.New(CreateStub, out Subprocess? master);
                if (err is not null)
                {
                    // Should never happen.
                    throw new InvalidOperationException("unable to initialize ptrace master: " + err.Message, err);
                }
                opts.StartupTimer.Reached("ptrace master process created");
                Subprocess.Master = master;
                s_initialized = true;
            }
        }
        opts.StartupTimer.Reached("waiting for membarrier");
        HostMemBarrier memBarrier = mbCh.GetAwaiter().GetResult();
        opts.StartupTimer.Reached("host membarrier probed");
        platform = new PTrace(new UseHostGlobalMemoryBarrier(memBarrier));
        return null;
    }

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => _memBarrier.HaveGlobalMemoryBarrier();

    /// <summary>Zero: the host manages page tables, so mapping cost does not depend on size.</summary>
    public ulong MapUnit() => 0;

    public Addr MinUserAddress() => MMapMinAddr.MinUserAddress();

    /// <summary>The first address that applications may not use: the stub.</summary>
    public Addr MaxUserAddress() => new(Stub.Start);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        Subprocess master = Subprocess.Master!;
        Exception? err = Subprocess.New(master.CreateStub, out Subprocess? sp);
        addressSpace = sp;
        return err;
    }

    public IContext NewContext(TaskContext ctx)
    {
        var c = new PtraceContext();
        c.Arch.Init(ctx);
        return c;
    }

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public Exception? GlobalMemoryBarrier() => _memBarrier.GlobalMemoryBarrier();

    public ISeccompInfo SeccompInfo() => new PtraceSeccomp();

    /// <summary>Unlimited (Go: math.MaxInt).</summary>
    public long ConcurrencyCount() => long.MaxValue;

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();

    /// <summary>Creates the master stub process (Go: createStub).</summary>
    private static (TracedThread? Thread, Exception? Err) CreateStub()
    {
        // Before Linux 4.8 seccomp ran before the ptrace emulation check, so
        // calls outside the filter hit the default action instead of
        // stopping. Since then seccomp runs only for injected calls, and
        // RET_KILL is safe.
        SeccompAction defaultAction;
        if (ProbeSeccomp())
        {
            Log.Infof($"Latest seccomp behavior found (kernel >= 4.8 likely)");
            defaultAction = SeccompAction.KillThread;
        }
        else
        {
            // Rely on SYSEMU; tracing with SYSEMU is broken.
            Log.Infof($"Legacy seccomp behavior found (kernel < 4.8 likely)");
            defaultAction = SeccompAction.Allow;
        }
        // SIGKILL as the exit signal: a stub that dies (OOM) takes this
        // process down, since its state cannot be recovered.
        // PTRACE_O_TRACEEXIT logs more about a stub that gets a fatal signal.
        return AttachedThread((ulong)LinuxAbi.SIGKILL | LinuxAbi.CLONE_FILES, defaultAction);
    }

    /// <summary>Forks a stub with the precompiled filter of defaultAction and attaches it.</summary>
    private static (TracedThread? Thread, Exception? Err) AttachedThread(ulong flags, SeccompAction defaultAction)
    {
        string name = StubfilterPkg.ProgramName(defaultAction);
        if (!Precompiled.GetPrecompiled(name, out PcsProgram? program))
        {
            throw new InvalidOperationException($"precompiled seccomp program {GoText.Quote(name)} not found");
        }
        BpfInstruction[] instrs;
        try
        {
            instrs = program!.RenderInstructions(new Values());
        }
        catch (SeccompException e)
        {
            return (null, new InvalidOperationException($"cannot render precompiled seccomp program {GoText.Quote(name)}: {e.Message}", e));
        }
        return ForkStub(flags, instrs);
    }

    /// <summary>Forks a stub process through the trampoline and attaches to it (Go: forkStub).</summary>
    private static (TracedThread? Thread, Exception? Err) ForkStub(ulong flags, BpfInstruction[] instrs)
    {
        // Remember the current pid for the pdeathsig race.
        ulong ppid = (ulong)Posix.RawSyscall6(Sysno.Getpid, 0, 0, 0, 0, 0, 0);
        // The child must drop the rseq registration of this thread; see StubCode.
        (ulong rseqArea, uint rseqSize) = RseqHost.Thread();
        // glibc registers at least the 32-byte original struct rseq.
        ulong rseqLen = Math.Max(rseqSize, 32u);
        long pid = PtraceHost.ForkStub((nint)Stub.Trampoline, flags, MemoryMarshal.AsBytes(instrs.AsSpan()), (ushort)instrs.Length, ppid, (nint)Stub.Start, rseqArea, rseqLen);
        if (pid < 0)
        {
            return (null, new LinuxErrorException((Errno)(uint)-pid));
        }
        var t = new TracedThread { Tgid = (int)pid, Tid = (int)pid };
        int sig = t.Wait(WaitOutcome.Stopped);
        if (sig != TracedThread.SIGSTOP)
        {
            return (null, new InvalidOperationException($"wait failed: expected SIGSTOP, got {sig}"));
        }
        t.Attach();
        t.GrabInitRegs();
        return (t, null);
    }

    /// <summary>
    /// Reports whether seccomp runs after ptrace notifications (Linux 4.8
    /// and later, or backports), with a destroyable probe process.
    /// </summary>
    private static bool ProbeSeccomp()
    {
        (TracedThread? t, Exception? err) = AttachedThread(0, SeccompAction.ReturnError);
        if (err is not null)
        {
            throw new InvalidOperationException($"seccomp probe failed: {err.Message}", err);
        }
        try
        {
            // sched_yield is not in the stub filter.
            Registers regs = Amd64.CreateSyscallRegs(in t!.InitRegs, (ulong)Sysno.SchedYield, []);
            long r = t.SetRegs(in regs);
            if (r != 0)
            {
                throw new InvalidOperationException($"ptrace set regs failed: {TracedThread.ErrText(r)}");
            }
            while (true)
            {
                // Attempt an emulation.
                r = PtraceHost.Ptrace(LinuxAbi.PTRACE_SYSEMU, t.Tid, 0, 0);
                if (r != 0)
                {
                    throw new InvalidOperationException($"ptrace syscall-enter failed: {TracedThread.ErrText(r)}");
                }
                int sig = t.Wait(WaitOutcome.Stopped);
                if (sig == TracedThread.SyscallEventTrap)
                {
                    // If the seccomp errno hook already ran, seccomp is
                    // first in line and the kernel is older than 4.8.
                    r = t.GetRegs(ref regs);
                    if (r != 0)
                    {
                        throw new InvalidOperationException($"ptrace get-regs failed: {TracedThread.ErrText(r)}");
                    }
                    Amd64.SyscallReturnValue(in regs, out ulong errno);
                    return errno != 0;
                }
            }
        }
        finally
        {
            t!.Destroy();
        }
    }

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = NewWithOptions(opts, out PTrace? p);
            platform = p;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => [new PtraceSeccomp()];
    }
}

/// <summary>The seccomp information of the ptrace platform (Go: ptraceSeccomp).</summary>
public sealed class PtraceSeccomp : ISeccompInfo
{
    /// <summary>The variable that holds the process id, known only at run time.</summary>
    public const string SelfPIDVarName = "ptrace_self_pid";

    public Values? Variables()
    {
        var vars = new Values();
        vars.SetUint64(SelfPIDVarName, (ulong)Environment.ProcessId);
        return vars;
    }

    public string ConfigKey() => "ptrace";

    public SyscallRules SyscallFilters(Values? vars) => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Ptrace] = new MatchAll(),
        [(ulong)Sysno.RtTgsigqueueinfo] = new PerArg(
            new EqualTo(vars?.GetUint64(SelfPIDVarName) ?? 0),
            new AnyValue(), // tid
            new EqualTo((ulong)LinuxAbi.SIGKILL)),
        [(ulong)Sysno.Tgkill] = new MatchAll(),
        [(ulong)Sysno.Wait4] = new MatchAll(),
    });

    public ulong[]? HottestSyscalls() => null;
}

/// <summary>The precompiled stub programs (Go: stubfilter_precompiled.go).</summary>
public static class Precompiled
{
    /// <summary>Whether precompilation was disabled at build time.</summary>
    public const bool PrecompilationDisabledAtBuildTime = false;

    private static readonly Lazy<Dictionary<string, PcsProgram>> s_programs = new(() =>
        StubfilterPkg.PrecompiledPrograms().ToDictionary(p => p.Name, StringComparer.Ordinal));

    /// <summary>The sorted names of the precompiled programs.</summary>
    public static string[] ProgramNames()
    {
        string[] names = [.. s_programs.Value.Keys];
        Array.Sort(names, StringComparer.Ordinal);
        return names;
    }

    /// <summary>Returns a copy of the named program, and whether it exists.</summary>
    public static bool GetPrecompiled(string programName, out PcsProgram? program)
    {
        if (!s_programs.Value.TryGetValue(programName, out PcsProgram? p))
        {
            program = null;
            return false;
        }
        program = new PcsProgram
        {
            Name = p.Name,
            Bytecode32 = (uint[])p.Bytecode32.Clone(),
            VarOffsets = new Dictionary<string, int[]?>(p.VarOffsets, StringComparer.Ordinal),
        };
        return true;
    }
}

/// <summary>Go's %+v text of the values in error messages.</summary>
internal static class GoFormat
{
    /// <summary>%+v of a *arch.Registers on amd64.</summary>
    public static string RegsPlusV(in Registers r)
    {
        var sb = new StringBuilder("&{PtraceRegs:{_:{}");
        void F(string n, ulong v) => sb.Append(' ').Append(n).Append(':').Append(v.ToString(CultureInfo.InvariantCulture));
        F("R15", r.R15);
        F("R14", r.R14);
        F("R13", r.R13);
        F("R12", r.R12);
        F("Rbp", r.Rbp);
        F("Rbx", r.Rbx);
        F("R11", r.R11);
        F("R10", r.R10);
        F("R9", r.R9);
        F("R8", r.R8);
        F("Rax", r.Rax);
        F("Rcx", r.Rcx);
        F("Rdx", r.Rdx);
        F("Rsi", r.Rsi);
        F("Rdi", r.Rdi);
        F("Orig_rax", r.Orig_rax);
        F("Rip", r.Rip);
        F("Cs", r.Cs);
        F("Eflags", r.Eflags);
        F("Rsp", r.Rsp);
        F("Ss", r.Ss);
        F("Fs_base", r.Fs_base);
        F("Gs_base", r.Gs_base);
        F("Ds", r.Ds);
        F("Es", r.Es);
        F("Fs", r.Fs);
        F("Gs", r.Gs);
        return sb.Append("}}").ToString();
    }

    /// <summary>%+v of a *fpu.State ([]byte).</summary>
    public static string BytesPlusV(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder("&[");
        for (int i = 0; i < b.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(b[i].ToString(CultureInfo.InvariantCulture));
        }
        return sb.Append(']').ToString();
    }
}

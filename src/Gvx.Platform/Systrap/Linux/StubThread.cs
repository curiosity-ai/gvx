// Port of the thread type of pkg/sentry/platform/systrap: subprocess.go
// (attach, detach, wait, syscall, and friends), systrap_unsafe.go,
// subprocess_amd64.go and subprocess_arm64.go (the register helpers, through
// LinuxArch), subprocess_linux.go
// (createStub, forkStub, detachForked), and rseq_xplat.go.
//
// Go returns wrapped errors; the port returns Errno values and logs the Go
// text where Go would wrap it. Every ptrace call runs on the ptrace worker
// thread (see PtraceWorker), as in Go.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Ptrace;
using LinuxAbi = Gvx.Abi.Linux;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;
using SignalInfo = Gvx.Abi.SignalInfo;
using StubfilterPkg = Gvx.Sentry.Platform.Systrap.Stubfilter.Stubfilter;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>What a wait expects (Go: waitOutcome).</summary>
internal enum StubWaitOutcome
{
    /// <summary>The process was stopped.</summary>
    Stopped,

    /// <summary>The process was killed.</summary>
    Killed,
}

/// <summary>Errors of the engine that Go keeps as sentinel values.</summary>
internal static class SystrapErr
{
    /// <summary>Go: errDeadSubprocess.</summary>
    public const Errno DeadSubprocess = UnmapRegions.DeadSubprocess;

    /// <summary>Go: errStubSeccompRejected.</summary>
    public const Errno StubSeccompRejected = (Errno)(GoErr.Base + 0x5302);

    /// <summary>Go: errNoForkEvent.</summary>
    public const Errno NoForkEvent = (Errno)(GoErr.Base + 0x5303);

    /// <summary>Go: errNoStubThread.</summary>
    public const Errno NoStubThread = (Errno)(GoErr.Base + 0x5304);

    /// <summary>Go: errStubThreadGone.</summary>
    public const Errno StubThreadGone = (Errno)(GoErr.Base + 0x5305);

    /// <summary>Go: errStuckContext.</summary>
    public const Errno StuckContext = (Errno)(GoErr.Base + 0x5306);

    /// <summary>Any other failure of a ptrace step; the log holds Go's text.</summary>
    public const Errno Failed = (Errno)(GoErr.Base + 0x5307);

    /// <summary>Go's text of an error.</summary>
    public static string Text(Errno e) => e switch
    {
        DeadSubprocess => "subprocess died",
        StubSeccompRejected => "seccomp says no",
        NoForkEvent => "the kernel reported no new process",
        NoStubThread => "no stub thread to interrupt",
        StubThreadGone => "stub thread does not exist",
        StuckContext => "systrap context is stuck",
        Failed => "systrap stub operation failed",
        _ => e.Message(),
    };

    /// <summary>The restart errnos that ptrace reveals at syscall exit.</summary>
    public const Errno ERESTARTSYS = (Errno)512;
    public const Errno ERESTARTNOINTR = (Errno)513;
    public const Errno ERESTARTNOHAND = (Errno)514;
}

/// <summary>A traced thread (Go: thread).</summary>
internal sealed class StubThread
{
    internal const int SIGTRAP = 5;
    internal const int SIGSTOP = 19;
    internal const int SIGCHLD = 17;
    internal const int SIGKILL = 9;
    internal const int SIGSYS = 31;
    internal const int SIGCONT = 18;
    internal const int SIGSEGV = 11;

    /// <summary>The size of the syscall instruction (Go: initRegsRipAdjustment).</summary>
    internal const ulong InitRegsRipAdjustment = 2;

    public int Tgid;
    public int Tid;

    /// <summary>A stack ID in Subprocess.SysmsgStackPool.</summary>
    public ulong SysmsgStackID;

    /// <summary>The initial registers, used for injected system calls.</summary>
    public HostRegs InitRegs;

    private string? _logPrefix;

    // Scratch memory with a fixed address for kernel arguments. Only the
    // ptrace worker thread uses it.
    private static readonly ulong[] s_scratch = GC.AllocateArray<ulong>(2, pinned: true);
    private static readonly nint s_scratchAddr = Marshal.UnsafeAddrOfPinnedArrayElement(s_scratch, 0);

    private string LogPrefix => _logPrefix ??= $"[{Tgid,4}:{Tid,4}] ";

    public void Debugf(string msg)
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"{LogPrefix}{msg}");
        }
    }

    public void Warningf(string msg) => Log.Warningf($"{LogPrefix}{msg}");

    /// <summary>Gets the general purpose registers.</summary>
    public Errno GetRegs(ref HostRegs regs) =>
        HostErrno.FromResult(PtraceHost.GetRegSet(Tid, LinuxAbi.NT_PRSTATUS, regs.PrstatusBytes));

    /// <summary>Sets the general purpose registers.</summary>
    public Errno SetRegs(in HostRegs regs) =>
        HostErrno.FromResult(PtraceHost.SetRegSet(Tid, LinuxAbi.NT_PRSTATUS, regs.PrstatusBytesR));

    /// <summary>Gets the information of the signal that caused the stop.</summary>
    public Errno GetSignalInfo(ref SignalInfo si) =>
        HostErrno.FromResult(PtraceHost.GetSigInfo(Tid, MemoryMarshal.AsBytes(new Span<SignalInfo>(ref si))));

    /// <summary>Gets the message of the ptrace event that just happened.</summary>
    public Errno GetEventMessage(out ulong msg) => HostErrno.FromResult(PtraceHost.GetEventMsg(Tid, out msg));

    /// <summary>Sets the signal mask of the attached thread (Go: PTRACE_SETSIGMASK).</summary>
    public Errno SetSigMask(ulong mask)
    {
        s_scratch[0] = mask;
        return HostErrno.FromResult(PtraceHost.Ptrace(LinuxAbi.PTRACE_SETSIGMASK, Tid, 8, (ulong)s_scratchAddr));
    }

    /// <summary>Attaches to the thread and sets the trace options (Go: attach).</summary>
    public Errno Attach()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_ATTACH, Tid, 0, 0);
        if (r != 0)
        {
            Log.Warningf($"unable to attach: {HostErrno.FromResult(r).Message()}");
            return HostErrno.FromResult(r);
        }
        // PTRACE_ATTACH sends SIGSTOP and wakes a tracee that the SIGSTOP of
        // CLONE_PTRACE stopped, so expect signal-delivery-stop with SIGSTOP.
        Errno e = Wait(StubWaitOutcome.Stopped, out int sig);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"wait failed: {SystrapErr.Text(e)}");
            return e;
        }
        if (sig != SIGSTOP)
        {
            Log.Warningf($"wait failed: expected SIGSTOP, got {sig}");
            return SystrapErr.Failed;
        }
        return Init();
    }

    /// <summary>Reads InitRegs, with the IP on the stub's syscall instruction and no stack (Go: grabInitRegs).</summary>
    public void GrabInitRegs()
    {
        Errno e = GetRegs(ref InitRegs);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"ptrace get regs failed: {e.Message()}");
        }
        LinuxArch.AdjustInitRegs(ref InitRegs);
    }

    /// <summary>Detaches from the thread, which enters group-stop (Go: detach).</summary>
    public void Detach()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, Tid, 0, SIGSTOP);
        if (r != 0)
        {
            throw new InvalidOperationException($"can't detach new clone: {HostErrno.FromResult(r).Message()}");
        }
    }

    /// <summary>Throws with message, the registers, and the stub address (Go: dumpAndPanic).</summary>
    public void DumpAndPanic(string message)
    {
        var regs = default(HostRegs);
        message += "\n";
        Errno e = GetRegs(ref regs);
        if (e == Errno.NOERRNO)
        {
            message += LinuxArch.DumpRegs(in regs);
        }
        else
        {
            Log.Warningf($"unable to get registers: {e.Message()}");
        }
        message += $"stubStart\t = {LinuxStub.Start:x16}\n";
        throw new InvalidOperationException(message);
    }

    private Errno UnexpectedStubExit()
    {
        Errno r = GetEventMessage(out ulong msg);
        var status = new HostWaitStatus((uint)msg);
        if (status.Signaled() && status.Signal() == SIGKILL)
        {
            // Only a user or the OOM killer sends SIGKILL; nothing is wrong in gVisor.
            Log.Warningf($"The ptrace stub process {Tgid} has been killed by SIGKILL.");
            Errno ke = Gvx.Sighandling.Sighandling.KillItself();
            if (ke != Errno.NOERRNO)
            {
                Log.Warningf($"failed to kill the process {Tgid}:{Tid}: {ke.Message()}");
                return SystrapErr.Failed;
            }
        }
        string err = r == Errno.NOERRNO ? "<nil>" : r.Message();
        Log.Warningf($"wait failed: the process {Tgid}:{Tid} exited: {msg:x} (err {err}): subprocess died");
        return SystrapErr.DeadSubprocess;
    }

    /// <summary>
    /// Waits for a stop or an exit (Go: wait). For a stop sig is the stop
    /// signal, with the trap cause in bits 8 and up for SIGTRAP; for an exit
    /// it is the exit status.
    /// </summary>
    public Errno Wait(StubWaitOutcome outcome, out int sig)
    {
        sig = 0;
        while (true)
        {
            long r = Posix.Wait4(Tid, out int raw, LinuxAbi.WALL | LinuxAbi.WUNTRACED);
            Errno e = HostErrno.FromResult(r);
            if (e == Errno.EINTR || e == Errno.EAGAIN)
            {
                continue;
            }
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"ptrace wait failed: {e.Message()}");
                return e;
            }
            if (r != Tid)
            {
                Log.Warningf($"ptrace wait returned {r}, expected {Tid}");
                return SystrapErr.Failed;
            }
            var status = new HostWaitStatus((uint)raw);
            if (outcome == StubWaitOutcome.Stopped)
            {
                if (!status.Stopped())
                {
                    Log.Warningf($"ptrace status unexpected: got {status}, wanted stopped (subprocess died)");
                    return SystrapErr.DeadSubprocess;
                }
                int stopSig = status.StopSignal();
                if (stopSig == 0)
                {
                    continue; // Spurious stop.
                }
                if (stopSig == SIGTRAP)
                {
                    if (status.TrapCause() == LinuxAbi.PTRACE_EVENT_EXIT)
                    {
                        return UnexpectedStubExit();
                    }
                    // Re-encode the trap cause the way it's expected.
                    sig = stopSig | (status.TrapCause() << 8);
                    return Errno.NOERRNO;
                }
                sig = stopSig;
                return Errno.NOERRNO;
            }
            if (!status.Exited() && !status.Signaled())
            {
                Log.Warningf($"ptrace status unexpected: got {status}, wanted exited");
                return SystrapErr.Failed;
            }
            sig = status.ExitStatus();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Kills the thread (Go: kill).</summary>
    public void Kill() => PtraceHost.Tgkill(Tgid, Tid, SIGKILL);

    /// <summary>Kills a manually created thread and waits for it (Go: destroy).</summary>
    public void Destroy()
    {
        Detach();
        PtraceHost.Tgkill(Tgid, Tid, SIGKILL);
        Wait(StubWaitOutcome.Killed, out _);
    }

    /// <summary>Sets TRACESYSGOOD, TRACEEXIT, EXITKILL, and TRACEFORK (Go: init).</summary>
    private Errno Init()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_SETOPTIONS, Tid, 0,
            LinuxAbi.PTRACE_O_TRACESYSGOOD | LinuxAbi.PTRACE_O_TRACEEXIT | LinuxAbi.PTRACE_O_EXITKILL | LinuxAbi.PTRACE_O_TRACEFORK);
        if (r != 0)
        {
            Log.Warningf($"ptrace set options failed: {HostErrno.FromResult(r).Message()}");
        }
        return HostErrno.FromResult(r);
    }

    /// <summary>
    /// Runs one injected system call (Go: syscall). forkedPID is the pid of
    /// a process that the call created. A failed call returns its errno.
    /// </summary>
    public Errno Syscall(ref HostRegs regs, out ulong rval, out ulong forkedPID)
    {
        rval = 0;
        forkedPID = 0;
        Errno e = SetRegs(in regs);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"ptrace set regs failed: {e.Message()}");
            return e;
        }
        while (true)
        {
            // The task stops on the trap instruction right after the syscall instruction.
            long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_CONT, Tid, 0, 0);
            if (r != 0)
            {
                Log.Warningf($"ptrace syscall-enter failed: {HostErrno.FromResult(r).Message()}");
                return HostErrno.FromResult(r);
            }
            e = Wait(StubWaitOutcome.Stopped, out int sig);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            if (sig == SIGTRAP)
            {
                // Reached the trap instruction after the system call.
                break;
            }
            if (sig == (SIGTRAP | (LinuxAbi.PTRACE_EVENT_FORK << 8)))
            {
                // The kernel created a process; the thread is not at the trap yet.
                e = GetEventMessage(out ulong pid);
                if (e != Errno.NOERRNO)
                {
                    Log.Warningf($"cannot get the PID of the new process: {e.Message()}");
                    return e;
                }
                forkedPID = pid;
                // Detach now, so that the process runs while the thread goes
                // to the trap instruction.
                e = DetachForked(pid);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                continue;
            }
            if (sig == SIGSYS)
            {
                var si = default(SignalInfo);
                e = GetSignalInfo(ref si);
                if (e != Errno.NOERRNO)
                {
                    Log.Warningf($"cannot get signal info: {e.Message()}");
                    return e;
                }
                if (si.Code == LinuxAbi.SYS_SECCOMP)
                {
                    return SystrapErr.StubSeccompRejected;
                }
            }
            // Some other signal caused a thread stop; ignore.
            if (sig != SIGSTOP && sig != SIGCHLD)
            {
                Log.Warningf($"The thread {Tgid}:{Tid} has been interrupted by {sig}");
            }
        }
        e = GetRegs(ref regs);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"ptrace get regs failed: {e.Message()}");
            return e;
        }
        return LinuxArch.SyscallReturnValue(in regs, out rval);
    }

    /// <summary>Extracts the return value of a system call (Go: syscallReturnValue).</summary>
    public static Errno SyscallReturnValue(in Amd64Regs regs, out ulong rval)
    {
        long r = (long)regs.Rax;
        if (r < 0)
        {
            rval = 0;
            return (Errno)(uint)-r;
        }
        rval = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>Sets up registers for a system call (Go: createSyscallRegs).</summary>
    public static Amd64Regs CreateSyscallRegs(in Amd64Regs initRegs, ulong sysno, ReadOnlySpan<ulong> args)
    {
        Amd64Regs regs = initRegs;
        regs.Rax = sysno;
        regs.Rdi = args.Length >= 1 ? args[0] : 0;
        regs.Rsi = args.Length >= 2 ? args[1] : 0;
        regs.Rdx = args.Length >= 3 ? args[2] : 0;
        regs.R10 = args.Length >= 4 ? args[3] : 0;
        regs.R8 = args.Length >= 5 ? args[4] : 0;
        regs.R9 = args.Length >= 6 ? args[5] : 0;
        return regs;
    }

    /// <summary>
    /// Runs an injected system call and restarts it while the kernel asks
    /// for a restart (Go: syscallIgnoreInterrupt).
    /// </summary>
    public Errno SyscallIgnoreInterrupt(in HostRegs initRegs, ulong sysno, ReadOnlySpan<ulong> args, out ulong rval)
    {
        while (true)
        {
            HostRegs regs = LinuxArch.CreateSyscallRegs(in initRegs, sysno, args);
            Errno e = Syscall(ref regs, out rval, out _);
            switch (e)
            {
                case SystrapErr.ERESTARTSYS:
                case SystrapErr.ERESTARTNOINTR:
                case SystrapErr.ERESTARTNOHAND:
                    continue;
                case SystrapErr.StubSeccompRejected:
                    Log.Warningf($"cannot inject system call {sysno}: seccomp says no");
                    return e;
                default:
                    if (sysno == Nr.Munmap && UnmapRegions.IsForkStubSealedSweep(args, e, LinuxStub.ROMapEnd, LinuxStub.MaximumUserAddress))
                    {
                        rval = 0;
                        return Errno.NOERRNO;
                    }
                    return e;
            }
        }
    }

    /// <summary>
    /// Creates a sysmsg thread from this one (Go: clone). The thread starts
    /// stopped, and any thread may attach it. CLONE_THREAD is not set: the
    /// stub has a SIGSTOP queued, which would stop an untraced thread that
    /// shares its signal queue.
    /// </summary>
    public Errno Clone(out StubThread? thread)
    {
        thread = null;
        ulong flags = LinuxAbi.CLONE_FILES | LinuxAbi.CLONE_FS | LinuxAbi.CLONE_PTRACE | LinuxAbi.CLONE_VM | (ulong)LinuxAbi.SIGKILL;
        Errno e = SyscallIgnoreInterrupt(in InitRegs, Nr.Clone, [flags], out ulong rval);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        thread = new StubThread { Tgid = (int)rval, Tid = (int)rval };
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Creates a stub process as a child of this stub (Go: thread.createStub).
    /// The returned thread is in group-stop and has no tracer.
    /// </summary>
    public Errno CreateStub(out StubThread? child)
    {
        child = null;
        // Rbx (x9 on arm64) tells the stub to clone a stub process.
        HostRegs regs = InitRegs;
        LinuxArch.InitChildProcessPPID(ref regs);
        // The child runs untraced after the detach in Syscall, sets up
        // PDEATHSIG, and stops itself with SIGSTOP.
        HostRegs cloneRegs = LinuxArch.CreateSyscallRegs(in regs, Nr.Clone, [LinuxAbi.CLONE_FILES | LinuxAbi.CLONE_PARENT | (ulong)LinuxAbi.SIGCHLD]);
        Errno e = Syscall(ref cloneRegs, out _, out ulong childPID);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"creating stub process: {SystrapErr.Text(e)}");
            return e;
        }
        if (childPID == 0)
        {
            Log.Warningf($"creating stub process: the kernel reported no new process");
            return SystrapErr.NoForkEvent;
        }
        var childT = new StubThread { Tgid = (int)childPID, Tid = (int)childPID };
        // Wait for the group-stop, so that a later attach does not stop the bootstrap.
        e = childT.Wait(StubWaitOutcome.Stopped, out _);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"cannot wait for the group-stop of the new stub process: {SystrapErr.Text(e)}");
            return e;
        }
        child = childT;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Waits for the first stop of a process that a traced thread created and
    /// detaches without a signal; a first stop other than SIGSTOP kills it
    /// (Go: detachForked).
    /// </summary>
    private static Errno DetachForked(ulong pid)
    {
        var child = new StubThread { Tgid = (int)pid, Tid = (int)pid };
        Errno e = child.Wait(StubWaitOutcome.Stopped, out int sig);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"cannot wait for the first stop of the new process: {SystrapErr.Text(e)}");
            return e;
        }
        if (sig != SIGSTOP)
        {
            child.Destroy();
            Log.Warningf($"first stop of the new process: expected SIGSTOP, got {sig}");
            return SystrapErr.Failed;
        }
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, child.Tid, 0, 0);
        if (r != 0)
        {
            Log.Warningf($"cannot detach from the new process: {HostErrno.FromResult(r).Message()}");
            return HostErrno.FromResult(r);
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Forks a fresh stub process through the trampoline and attaches it
    /// (Go: createStub with attachedThread and forkStub). Unregisters the
    /// rseq area of the calling thread in the child (Go: createStubWithoutRseq).
    /// </summary>
    public static Errno ForkStub(out StubThread? thread)
    {
        thread = null;
        Bpf.Instruction[] instrs = LinuxStub.RenderStubFilter(StubfilterPkg.StubProcessName,
            StubfilterPkg.StubProcessVars(LinuxStub.Start, LinuxStub.ROMapEnd - LinuxStub.Start));
        // The current pid for the pdeathsig race.
        ulong ppid = (ulong)Posix.RawSyscall6(Nr.Getpid, 0, 0, 0, 0, 0, 0);
        (ulong rseqArea, uint rseqSize) = RseqHost.Thread();
        ulong rseqLen = Math.Max(rseqSize, 32u);
        // SIGCHLD is the exit signal; a stub never exits on its own.
        long pid = PtraceHost.ForkStub(LinuxStub.Trampoline, LinuxAbi.CLONE_FILES | (ulong)LinuxAbi.SIGCHLD,
            MemoryMarshal.AsBytes(instrs.AsSpan()), (ushort)instrs.Length, ppid, (nint)LinuxStub.InitProcess, rseqArea, rseqLen);
        if (pid < 0)
        {
            return HostErrno.FromResult(pid);
        }
        var t = new StubThread { Tgid = (int)pid, Tid = (int)pid };
        Errno e = t.Wait(StubWaitOutcome.Stopped, out int sig);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"wait failed: {SystrapErr.Text(e)}");
            return e;
        }
        if (sig != SIGSTOP)
        {
            Log.Warningf($"wait failed: expected SIGSTOP, got {sig}");
            return SystrapErr.Failed;
        }
        e = t.Attach();
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        t.GrabInitRegs();
        e = t.SyscallIgnoreInterrupt(in t.InitRegs, Nr.Munmap, [LinuxStub.ROMapEnd, LinuxStub.MaximumUserAddress - LinuxStub.ROMapEnd], out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        // On arm64, disable pointer authentication; future stub processes
        // inherit it (Go: createStub).
        e = t.DisablePointerAuth();
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        thread = t;
        return Errno.NOERRNO;
    }

    private static bool s_pointerAuthWarned;

    /// <summary>
    /// Disables all pointer authentication address keys of the thread on
    /// arm64 hosts that have them (Go: disablePointerAuth and
    /// setEnabledPointerAuthKeys of systrap_arm64.go and
    /// systrap_arm64_unsafe.go). Kernels before 5.13 refuse with EINVAL,
    /// which is ignored after one warning.
    /// </summary>
    public Errno DisablePointerAuth()
    {
        if (!LinuxArch.IsArm64 || !Gvx.Cpuid.Arm64.Cpuid.HostFeatureSet().HasPointerAuth())
        {
            return Errno.NOERRNO;
        }
        Span<byte> keys = stackalloc byte[8];
        keys.Clear();
        Errno e = HostErrno.FromResult(PtraceHost.SetRegSet(Tid, LinuxAbi.NT_ARM_PAC_ENABLED_KEYS, keys));
        if (e == Errno.EINVAL)
        {
            if (!s_pointerAuthWarned)
            {
                s_pointerAuthWarned = true;
                Log.Warningf($"Unable to disable pointer authentication for application processes (is the host kernel 5.13 or greater?): {e.Message()}");
            }
            return Errno.NOERRNO;
        }
        return e;
    }

    /// <summary>Reaps the process pid, waiting for its exit when it is a child (Go: reapChild).</summary>
    public static void ReapChild(int pid)
    {
        int options = LinuxAbi.WALL | LinuxAbi.WNOHANG;
        while (true)
        {
            long r = Posix.Wait4(pid, out _, options);
            Errno e = HostErrno.FromResult(r);
            if (e == Errno.EINTR)
            {
                continue;
            }
            if (e == Errno.ECHILD)
            {
                return;
            }
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"systrap: wait4 of process {pid} failed: {e.Message()}");
                return;
            }
            if (r == 0)
            {
                // A child that has not exited yet.
                options = LinuxAbi.WALL;
                continue;
            }
            return;
        }
    }
}
